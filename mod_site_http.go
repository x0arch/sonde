package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// Web server forensics (Nginx / OpenResty / Apache / ETag / Proxy)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Passive detection of WAF / CDN / Anti-DDoS and application stack
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Extended catalog of common entry points after '/' + JS bundle parsing + Soft-404 filter
// ---------------------------------------------------------------------------

type reconPathSpec struct {
	Path       string
	Category   string
	ExpectKind string // any | text | xml | json
}

var curatedReconCatalog = []reconPathSpec{
	// Tier 1: Core RFC standards, authentication, admin panels, and basic APIs
	{"/robots.txt", "Indexing (RFC 9309)", "text"},
	{"/sitemap.xml", "Sitemap (XML)", "xml"},
	{"/.well-known/security.txt", "Security Policy (RFC 9116)", "text"},
	{"/site.webmanifest", "App Manifest (PWA)", "json"},
	{"/login", "Authentication", "any"},
	{"/login.php", "Authentication (PHP)", "any"},
	{"/signin", "Authentication", "any"},
	{"/sign-in", "Authentication", "any"},
	{"/register", "Account Registration", "any"},
	{"/register.php", "Registration (PHP)", "any"},
	{"/signup", "Account Registration", "any"},
	{"/sign-up", "Account Registration", "any"},
	{"/auth", "Auth Gateway / SSO", "any"},
	{"/auth/login", "Auth Gateway / SSO", "any"},
	{"/admin", "Admin Panel", "any"},
	{"/admin/", "Admin Panel", "any"},
	{"/admin.php", "Admin Panel (PHP)", "any"},
	{"/admin/login", "Admin Panel", "any"},
	{"/dashboard", "Dashboard / Control Panel", "any"},
	{"/panel", "Control Panel", "any"},
	{"/console", "Management Console", "any"},
	{"/api", "REST / HTTP API", "any"},
	{"/api/", "REST / HTTP API", "any"},
	{"/api/v1", "REST API (v1)", "any"},
	{"/api/v2", "REST API (v2)", "any"},
	{"/api/v3", "REST API (v3)", "any"},
	{"/api.php", "Server API Handler", "any"},
	{"/get.php", "Server Handler (PHP)", "any"},
	{"/ajax.php", "AJAX Handler (PHP)", "any"},
	{"/graphql", "GraphQL API", "any"},
	{"/openapi.json", "OpenAPI Specification", "json"},
	{"/swagger.json", "Swagger Specification", "json"},
	{"/swagger-ui/", "Swagger UI", "any"},
	{"/api-docs", "API Documentation", "any"},
	{"/docs", "Technical Documentation", "any"},
	{"/status", "Service Status", "any"},
	{"/health", "Healthcheck Probe", "any"},
	{"/healthz", "Healthcheck Probe (K8s)", "any"},
	{"/metrics", "Metrics Export / Telemetry", "text"},
	{"/wp-login.php", "CMS WordPress (Login)", "any"},
	{"/wp-json/", "CMS WordPress (REST API)", "json"},
	{"/bitrix/admin/", "CMS 1C-Bitrix (Admin)", "any"},
	{"/.well-known/openid-configuration", "OIDC / SSO Configuration", "json"},

	// Tier 2: Extended authentication, OAuth2/SAML, user portals, and profiles
	{"/user/login", "Authentication (Drupal/CMS)", "any"},
	{"/users/sign_in", "Authentication (Rails/Devise)", "any"},
	{"/account/login", "Authentication (ASP.NET)", "any"},
	{"/logout", "Session Logout", "any"},
	{"/logout.php", "Session Logout (PHP)", "any"},
	{"/forgot-password", "Password Recovery", "any"},
	{"/reset-password", "Password Reset", "any"},
	{"/password/reset", "Password Reset", "any"},
	{"/oauth/authorize", "OAuth 2.0 Authorization", "any"},
	{"/oauth2/authorize", "OAuth 2.0 Authorization", "any"},
	{"/oauth/token", "OAuth 2.0 Token Endpoint", "any"},
	{"/sso", "Single Sign-On (SSO)", "any"},
	{"/saml/login", "SAML SSO Endpoint", "any"},
	{"/.well-known/oauth-authorization-server", "OAuth 2.0 Metadata (RFC 8414)", "json"},
	{"/.well-known/jwks.json", "JWKS Public Keys", "json"},
	{"/.well-known/change-password", "Password Management (W3C)", "any"},
	{"/account", "User Account", "any"},
	{"/profile", "User Profile", "any"},
	{"/profile.php", "User Profile (PHP)", "any"},
	{"/user", "User Profile", "any"},
	{"/user.php", "User Profile (PHP)", "any"},
	{"/settings", "Profile Settings", "any"},
	{"/cabinet", "User Portal", "any"},
	{"/lk", "User Portal", "any"},
	{"/portal", "Client Portal", "any"},

	// Tier 3: CMS, infrastructure consoles, DB clients, and backoffice
	{"/cp", "Control Panel", "any"},
	{"/controlpanel", "Control Panel", "any"},
	{"/manage", "Management Interface", "any"},
	{"/manager", "Management Interface", "any"},
	{"/backend", "Application Backoffice", "any"},
	{"/moderation", "Moderation Interface", "any"},
	{"/staff", "Internal Staff Area", "any"},
	{"/cms", "CMS Panel", "any"},
	{"/wp-admin/", "CMS WordPress (Admin)", "any"},
	{"/administrator/", "CMS Joomla (Admin)", "any"},
	{"/typo3/", "CMS TYPO3 (Admin)", "any"},
	{"/ghost/", "CMS Ghost (Admin)", "any"},
	{"/strapi/", "Headless CMS Strapi", "any"},
	{"/directus/", "Headless CMS Directus", "any"},
	{"/phpmyadmin/", "Database Admin (phpMyAdmin)", "any"},
	{"/pma/", "Database Admin (phpMyAdmin)", "any"},
	{"/adminer.php", "Database Admin (Adminer)", "any"},
	{"/webmail", "Webmail", "any"},
	{"/roundcube/", "Webmail (Roundcube)", "any"},
	{"/grafana/", "Monitoring (Grafana)", "any"},
	{"/kibana/", "Log Analytics (Kibana)", "any"},
	{"/prometheus/", "Monitoring (Prometheus)", "any"},
	{"/keycloak/", "IAM / SSO (Keycloak)", "any"},
	{"/minio/health/live", "S3 Storage (MinIO Health)", "any"},

	// Tier 4: API protocols, schemas, RPC, webhooks, and server scripts
	{"/v1", "API Gateway (v1)", "any"},
	{"/v2", "API Gateway (v2)", "any"},
	{"/rest", "REST API", "any"},
	{"/rpc", "RPC Gateway", "any"},
	{"/jsonrpc", "JSON-RPC Endpoint", "any"},
	{"/trpc", "tRPC Endpoint", "any"},
	{"/graphiql", "GraphiQL Console", "any"},
	{"/playground", "API Playground", "any"},
	{"/odata", "OData API", "any"},
	{"/openapi.yaml", "OpenAPI Specification (YAML)", "text"},
	{"/swagger.yaml", "Swagger Specification (YAML)", "text"},
	{"/swagger/", "Swagger Interface", "any"},
	{"/swagger-ui.html", "Swagger UI", "any"},
	{"/v2/api-docs", "Springfox v2 Specification", "json"},
	{"/v3/api-docs", "Springdoc v3 Specification", "json"},
	{"/redoc", "ReDoc Documentation", "any"},
	{"/doc", "Technical Documentation", "any"},
	{"/documentation", "Technical Documentation", "any"},
	{"/post.php", "Server Handler (PHP)", "any"},
	{"/action.php", "Server Handler (PHP)", "any"},
	{"/handler.php", "Server Handler (PHP)", "any"},
	{"/process.php", "Server Handler (PHP)", "any"},
	{"/data.json", "Public JSON Source", "json"},
	{"/config.json", "Client Config (JSON)", "json"},
	{"/settings.json", "Client Config (JSON)", "json"},
	{"/version.json", "Release Metadata (JSON)", "json"},
	{"/webhook", "Webhook Receiver", "any"},
	{"/webhooks", "Webhooks Receiver", "any"},
	{"/callback", "OAuth / Webhook Callback", "any"},
	{"/socket.io/", "Socket.IO Transport", "any"},
	{"/ws", "WebSocket Gateway", "any"},

	// Tier 5: Diagnostics, Actuator, server status, and RFC / W3C manifests
	{"/status.php", "Service Status (PHP)", "any"},
	{"/ready", "Readiness Probe", "any"},
	{"/readyz", "Readiness Probe (K8s)", "any"},
	{"/livez", "Liveness Probe (K8s)", "any"},
	{"/ping", "Health Ping", "any"},
	{"/version", "Build Version", "any"},
	{"/info", "Service Metadata", "any"},
	{"/actuator", "Spring Boot Actuator", "json"},
	{"/actuator/health", "Spring Actuator Health", "json"},
	{"/actuator/info", "Spring Actuator Info", "json"},
	{"/actuator/prometheus", "Spring Actuator Metrics", "text"},
	{"/server-status", "Apache HTTPD Status", "any"},
	{"/nginx_status", "Nginx StubStatus", "text"},
	{"/fpm-status", "PHP-FPM Status", "any"},
	{"/sitemap_index.xml", "Sitemap Index (XML)", "xml"},
	{"/sitemap-index.xml", "Sitemap Index (XML)", "xml"},
	{"/humans.txt", "Project Metadata", "text"},
	{"/security.txt", "Security Policy (root)", "text"},
	{"/manifest.webmanifest", "App Manifest (W3C)", "json"},
	{"/manifest.json", "App Manifest (JSON)", "json"},
	{"/browserconfig.xml", "Tile Configuration (XML)", "xml"},
	{"/opensearch.xml", "OpenSearch Description", "xml"},
	{"/ads.txt", "Ad Authorization (IAB)", "text"},
	{"/app-ads.txt", "Mobile Ads (IAB)", "text"},
	{"/sellers.json", "Ad Sellers Registry (IAB)", "json"},
	{"/feed", "Syndication Feed (RSS/Atom)", "xml"},
	{"/feed.xml", "Syndication Feed (XML)", "xml"},
	{"/rss", "Syndication Feed (RSS)", "xml"},
	{"/rss.xml", "Syndication Feed (RSS)", "xml"},
	{"/atom.xml", "Syndication Feed (Atom)", "xml"},
	{"/crossdomain.xml", "Cross-Domain Policy (XML)", "xml"},
	{"/clientaccesspolicy.xml", "ClientAccess Policy (XML)", "xml"},
	{"/.well-known/assetlinks.json", "Android Digital Asset Links", "json"},
	{"/.well-known/apple-app-site-association", "Apple Universal Links (AASA)", "json"},
	{"/.well-known/gpc.json", "Global Privacy Control (W3C)", "json"},
	{"/.well-known/webfinger", "WebFinger Protocol (RFC 7033)", "json"},
	{"/.well-known/nodeinfo", "Fediverse NodeInfo Metadata", "json"},
	{"/.well-known/matrix/client", "Matrix Client Config", "json"},
	{"/.well-known/matrix/server", "Matrix Server Config", "json"},
	{"/.well-known/traffic-advice", "Proxy Traffic Advice Policy", "json"},

	// Tier 6: Common functional sections and web interaction endpoints
	{"/search", "Site Search", "any"},
	{"/search.php", "Site Search (PHP)", "any"},
	{"/upload", "File Upload", "any"},
	{"/upload.php", "File Upload (PHP)", "any"},
	{"/download", "Downloads", "any"},
	{"/downloads", "Downloads", "any"},
	{"/files", "File Directory", "any"},
	{"/blog", "Blog / Articles", "any"},
	{"/news", "News", "any"},
	{"/changelog", "Changelog", "any"},
	{"/releases", "Releases", "any"},
	{"/support", "Support", "any"},
	{"/help", "Help Center", "any"},
	{"/faq", "Knowledge Base / FAQ", "any"},
	{"/contact", "Contact Page", "any"},
	{"/about", "About Organization", "any"},
	{"/privacy", "Privacy Policy", "any"},
}

type soft404Baseline struct {
	StatusCode  int
	RedirectLoc string
	Title       string
	BodyLen     int
}

func calibrateSoft404(ctx context.Context, clientNoRedir *http.Client, origin string) (soft404Baseline, string) {
	base := soft404Baseline{}
	probeURL := fmt.Sprintf("%s/_sa_notfound_%d", origin, time.Now().UTC().UnixNano()%1_000_000)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return base, ""
	}
	applyDefaultHeaders(req)
	resp, err := clientNoRedir.Do(req)
	if err != nil {
		return base, ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	_ = resp.Body.Close()

	base.StatusCode = resp.StatusCode
	base.RedirectLoc = normalizeRedirectTarget(origin, resp.Header.Get("Location"))
	base.Title = extractShortTitle(body)
	base.BodyLen = len(body)

	errBody := ""
	if resp.StatusCode >= 400 && len(body) > 0 {
		errBody = string(body[:minInt(len(body), 20000)])
	}
	return base, errBody
}

func normalizeRedirectTarget(origin, loc string) string {
	loc = strings.TrimSpace(loc)
	if loc == "" {
		return ""
	}
	baseU, e1 := url.Parse(origin)
	relU, e2 := url.Parse(loc)
	if e1 != nil || e2 != nil {
		return loc
	}
	res := baseU.ResolveReference(relU)
	return strings.ToLower(res.Host) + res.Path
}

func isSoft404Response(base soft404Baseline, origin string, code int, loc string, title string, bodyLen int, homeTitle string, homeLen int) bool {
	if code == 404 || code == 410 || code == 0 {
		return true
	}
	if code >= 300 && code < 400 {
		normLoc := normalizeRedirectTarget(origin, loc)
		if base.StatusCode >= 300 && base.StatusCode < 400 && base.RedirectLoc != "" && normLoc == base.RedirectLoc {
			return true
		}
		// Redirect back to bare root '/' almost always indicates a catch-all for missing paths
		baseU, err := url.Parse(origin)
		if err == nil && normLoc == strings.ToLower(baseU.Host)+"/" {
			return true
		}
	}
	if code == 200 {
		// If the baseline nonexistent path also returns 200 with the same title and similar size (±15%)
		if base.StatusCode == 200 && base.BodyLen > 0 {
			diff := math.Abs(float64(bodyLen - base.BodyLen))
			if title == base.Title && diff <= math.Max(180, float64(base.BodyLen)*0.15) {
				return true
			}
		}
		// SPA fallback to exact homepage HTML
		if homeLen > 400 && title != "" && title == homeTitle {
			diff := math.Abs(float64(bodyLen - homeLen))
			if diff <= float64(homeLen)*0.06 {
				return true
			}
		}
	}
	return false
}

func isLikelyHTMLFallback(contentType string, body []byte) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml") {
		return true
	}
	head := strings.ToLower(strings.TrimSpace(string(body[:minInt(len(body), 300)])))
	return strings.HasPrefix(head, "<!doctype html") || strings.HasPrefix(head, "<html")
}

func isStaticAssetPath(p string) bool {
	clean := strings.ToLower(p)
	if idx := strings.IndexAny(clean, "?#"); idx >= 0 {
		clean = clean[:idx]
	}
	for _, ext := range []string{
		".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico",
		".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3", ".ogg", ".map",
	} {
		if strings.HasSuffix(clean, ext) {
			return true
		}
	}
	return false
}

func classifyPathCategory(p string) string {
	low := strings.ToLower(p)
	switch {
	case strings.Contains(low, "login") || strings.Contains(low, "signin") || strings.Contains(low, "auth") || strings.Contains(low, "openid") || strings.Contains(low, "password"):
		return "Authentication / Login"
	case strings.Contains(low, "register") || strings.Contains(low, "signup"):
		return "Registration"
	case strings.Contains(low, "admin") || strings.Contains(low, "dashboard") || strings.Contains(low, "panel") || strings.Contains(low, "bitrix"):
		return "Control Panel"
	case strings.Contains(low, "api") || strings.Contains(low, "graphql") || strings.Contains(low, "wp-json") || strings.Contains(low, "swagger") || strings.Contains(low, "openapi") || strings.Contains(low, "rpc"):
		return "API / Schema"
	case strings.Contains(low, "health") || strings.Contains(low, "status") || strings.Contains(low, "metric") || strings.Contains(low, "version") || strings.Contains(low, "ping"):
		return "Status / Monitoring"
	case strings.Contains(low, "robots.txt") || strings.Contains(low, "sitemap") || strings.Contains(low, "webmanifest") || strings.Contains(low, "manifest.json") || strings.Contains(low, "security.txt") || strings.Contains(low, "humans.txt") || strings.Contains(low, "ads.txt") || strings.Contains(low, "assetlinks") || strings.Contains(low, "apple-app"):
		return "Indexing / Manifest"
	case strings.Contains(low, "feed") || strings.Contains(low, "rss") || strings.Contains(low, "atom"):
		return "Syndication Feed"
	case strings.HasSuffix(strings.SplitN(low, "?", 2)[0], ".php") || strings.HasSuffix(strings.SplitN(low, "?", 2)[0], ".aspx") || strings.HasSuffix(strings.SplitN(low, "?", 2)[0], ".jsp"):
		return "Server Script"
	default:
		return "Page / Route"
	}
}

var (
	// Quoted or ES6 backtick routes inside JS: "/login.php", `/api/v1/${id}`
	reJSSlashRoute = regexp.MustCompile("[\"'`](/[a-zA-Z0-9._\\-/]{2,64})(?:\\?[^\"'`]{0,60}|\\$\\{[^\"'`]{0,60})?[\"'`]")
	// Server handlers with or without leading slash (including "get.php?p=" + ... and ES6 templates)
	reJSServerScript = regexp.MustCompile("[\"'`](/?[a-zA-Z0-9_\\-/]{1,48}\\.(?:php|asp|aspx|jsp|json|xml))(?:\\?[^\"'`]{0,60})?[\"'`]")
	// fetch / axios / jQuery AJAX arguments: fetch("..."), $.get("..."), $.post("..."), url: "..."
	reJSAjaxCall = regexp.MustCompile("(?i)(?:fetch|axios\\.(?:get|post|put|delete)|\\$\\.(?:get|post|getJSON|ajax)|\\burl\\s*:)\\s*\\(?\\s*[\"'`](/?[a-zA-Z0-9._\\-/]{2,64})(?:\\?[^\"'`]{0,60}|\\$\\{[^\"'`]{0,60})?[\"'`]")
)

func cleanExtractedJSPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if idx := strings.Index(raw, "${"); idx >= 0 {
		raw = raw[:idx]
	}
	if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
		raw = raw[:idx]
	}
	raw = strings.TrimRight(raw, "/")
	if raw == "" || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/cdn-cgi") {
		return ""
	}
	low := strings.ToLower(raw)
	// Filter out MIME types, dates, JS/CSS library paths, and locales
	for _, badPfx := range []string{
		"text/", "/text/", "application/", "/application/", "image/", "/image/",
		"audio/", "video/", "multipart/", "font/", "/public/css", "/public/img",
		"/static/css", "/static/img", "/assets/css",
	} {
		if strings.HasPrefix(low, badPfx) {
			return ""
		}
	}
	if strings.ContainsAny(raw, " <>*{}()\\;$") {
		return ""
	}
	if isStaticAssetPath(raw) || strings.HasSuffix(low, ".js") {
		return ""
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	clean := path.Clean(raw)
	if clean == "." || clean == "/" || len(clean) < 2 {
		return ""
	}
	return clean
}

func extractRoutesFromJSCode(jsBlob string) []string {
	if len(jsBlob) > 300_000 {
		jsBlob = jsBlob[:300_000]
	}
	seen := map[string]bool{}
	var out []string
	add := func(cand string) {
		p := cleanExtractedJSPath(cand)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}

	for _, m := range reJSAjaxCall.FindAllStringSubmatch(jsBlob, 150) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	for _, m := range reJSServerScript.FindAllStringSubmatch(jsBlob, 150) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	for _, m := range reJSSlashRoute.FindAllStringSubmatch(jsBlob, 200) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	return out
}

func isVendorScriptURL(u string) bool {
	low := strings.ToLower(u)
	for _, v := range []string{
		"jquery", "bootstrap", "popper", "tailwind", "fontawesome", "chart.js", "chart.min",
		"canvasjs", "gtag", "analytics", "polyfill", "modernizr", "swiper", "lodash", "moment",
	} {
		if strings.Contains(low, v) {
			return true
		}
	}
	return false
}

func fetchAndScanLocalJSBundles(ctx context.Context, client *http.Client, scriptURLs []string) ([]string, int) {
	var targets []string
	seenU := map[string]bool{}
	for _, u := range scriptURLs {
		if !seenU[u] && !isVendorScriptURL(u) {
			seenU[u] = true
			targets = append(targets, u)
			if len(targets) >= 6 {
				break
			}
		}
	}
	if len(targets) == 0 {
		return nil, 0
	}

	var mu sync.Mutex
	var routes []string
	seenR := map[string]bool{}
	var scanned int32
	var wg sync.WaitGroup

	for _, su := range targets {
		wg.Add(1)
		go func(scriptURL string) {
			defer wg.Done()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, scriptURL, nil)
			if err != nil {
				return
			}
			applyDefaultHeaders(req)
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 262_144))
			_ = resp.Body.Close()
			if resp.StatusCode != 200 || len(body) == 0 {
				return
			}
			atomic.AddInt32(&scanned, 1)
			found := extractRoutesFromJSCode(string(body))
			mu.Lock()
			for _, r := range found {
				if !seenR[r] {
					seenR[r] = true
					routes = append(routes, r)
				}
			}
			mu.Unlock()
		}(su)
	}
	wg.Wait()
	sort.Strings(routes)
	return routes, int(scanned)
}

func parseRobotsTxt(text string) (sitemaps, disallows, allows []string) {
	sitemaps, disallows, allows = []string{}, []string{}, []string{}
	seenS, seenD, seenA := map[string]bool{}, map[string]bool{}, map[string]bool{}
	lines := strings.Split(text, "\n")
	if len(lines) > 600 {
		lines = lines[:600]
	}
	for _, line := range lines {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:colon]))
		v := strings.TrimSpace(line[colon+1:])
		if v == "" {
			continue
		}
		switch k {
		case "sitemap":
			if !seenS[v] && len(sitemaps) < 6 {
				seenS[v] = true
				sitemaps = append(sitemaps, v)
			}
		case "disallow":
			if v != "/" && !seenD[v] && len(disallows) < 30 {
				seenD[v] = true
				disallows = append(disallows, v)
			}
		case "allow":
			if v != "/" && !seenA[v] && len(allows) < 15 {
				seenA[v] = true
				allows = append(allows, v)
			}
		}
	}
	return sitemaps, disallows, allows
}

var reSitemapLoc = regexp.MustCompile(`(?is)<(?:\w+:)?loc\b[^>]*>\s*([^<\s]+)\s*</(?:\w+:)?loc>`)

func parseSitemapXMLPaths(xmlBytes []byte, targetHost, baseDomain string) ([]string, []string) {
	if len(xmlBytes) > 650_000 {
		xmlBytes = xmlBytes[:650_000]
	}
	matches := reSitemapLoc.FindAllSubmatch(xmlBytes, 1500)
	var paths []string
	seenPath := map[string]bool{}
	subSet := map[string]bool{}

	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		rawLoc := html.UnescapeString(strings.TrimSpace(string(m[1])))
		u, err := url.Parse(rawLoc)
		if err != nil {
			continue
		}
		h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if h != "" && (h == baseDomain || strings.HasSuffix(h, "."+baseDomain)) && h != targetHost {
			subSet[h] = true
		}
		if h == "" || h == targetHost {
			p := u.Path
			if p == "" {
				p = "/"
			}
			if !seenPath[p] {
				seenPath[p] = true
				paths = append(paths, p)
			}
		}
	}
	subs := make([]string, 0, len(subSet))
	for s := range subSet {
		subs = append(subs, s)
	}
	sort.Strings(subs)
	return paths, subs
}

type probeCandidate struct {
	Path       string
	Category   string
	ExpectKind string
	Sources    []string
	FromPage   bool
}

func runReconPathsAndJS(
	ctx context.Context,
	proxy *ProxyConfig,
	timeout time.Duration,
	origin, finalHost, baseDomain string,
	homeTitle string,
	homeLen int,
	htmlRoutes []string,
	preExtractedJSRoutes []string,
	jsBundlesScanned int,
	inlineJSRoutes []string,
	pm *SitePathMap,
	onProgress func(done, total int),
) (sitemapPaths, sitemapSubs, jsRoutes, auxBanners []string, error404Body string) {
	t := timeout
	if t > 5*time.Second {
		t = 5 * time.Second
	}
	clientNoRedir := NewHTTPClient(proxy, t, true, false)
	defer clientNoRedir.CloseIdleConnections()
	clientFollow := NewHTTPClient(proxy, t, true, true)
	defer clientFollow.CloseIdleConnections()

	base404, errBody := calibrateSoft404(ctx, clientNoRedir, origin)
	error404Body = errBody
	jsRoutes = preExtractedJSRoutes
	pm.JSBundlesScanned = jsBundlesScanned

	// 2. Build unified candidate pool: standard entry points + routes found on page and in JS bundles
	candMap := make(map[string]*probeCandidate)
	var candOrder []string

	addCand := func(p, cat, expect, src string, fromPage bool) {
		p = strings.TrimSpace(p)
		if p == "" || p == "/" {
			return
		}
		if idx := strings.IndexAny(p, "#"); idx >= 0 {
			p = p[:idx]
		}
		baseOnly := strings.SplitN(p, "?", 2)[0]
		if baseOnly == "" || baseOnly == "/" || isStaticAssetPath(baseOnly) {
			return
		}
		if !strings.HasPrefix(baseOnly, "/") {
			baseOnly = "/" + baseOnly
		}
		rec, exists := candMap[baseOnly]
		if !exists {
			if cat == "" {
				cat = classifyPathCategory(baseOnly)
			}
			if expect == "" {
				expect = "any"
			}
			rec = &probeCandidate{
				Path:       baseOnly,
				Category:   cat,
				ExpectKind: expect,
				Sources:    []string{src},
				FromPage:   fromPage,
			}
			candMap[baseOnly] = rec
			candOrder = append(candOrder, baseOnly)
			return
		}
		if fromPage {
			rec.FromPage = true
		}
		hasS := false
		for _, s := range rec.Sources {
			if s == src {
				hasS = true
				break
			}
		}
		if !hasS {
			rec.Sources = append(rec.Sources, src)
		}
	}

	pm.CatalogChecked = len(curatedReconCatalog)
	for _, sp := range curatedReconCatalog {
		addCand(sp.Path, sp.Category, sp.ExpectKind, "Catalog", false)
	}
	extraBudget := 28
	for _, hr := range htmlRoutes {
		if _, exists := candMap[hr]; !exists {
			if extraBudget <= 0 {
				continue
			}
			extraBudget--
		}
		addCand(hr, "", "any", "HTML", true)
	}
	for _, ir := range inlineJSRoutes {
		if _, exists := candMap[ir]; !exists {
			if extraBudget <= 0 {
				continue
			}
			extraBudget--
		}
		addCand(ir, "", "any", "Inline-JS", true)
	}
	for _, jr := range jsRoutes {
		if _, exists := candMap[jr]; !exists {
			if extraBudget <= 0 {
				continue
			}
			extraBudget--
		}
		addCand(jr, "", "any", "JS Bundle", true)
	}

	// Sort dispatch queue so real HTML/JS links are probed before catalog entries
	// (deterministic order prior to any WAF rate-limit).
	sort.SliceStable(candOrder, func(i, j int) bool {
		ci, cj := candMap[candOrder[i]], candMap[candOrder[j]]
		if ci.FromPage != cj.FromPage {
			return ci.FromPage
		}
		return false
	})

	totalToProbe := len(candOrder)
	discovered := make([]*DiscoveredPathEntry, totalToProbe)

	var mu sync.Mutex
	var doneCount int32
	var wafChallenges int32
	var wg sync.WaitGroup
	// 6 concurrent workers in candOrder priority over the warmed HTTP/2 session
	sem := make(chan struct{}, 6)

	for i, key := range candOrder {
		if ctx.Err() != nil {
			break
		}
		cand := candMap[key]
		// If WAF starts mass-blocking dictionary probes with challenge pages (>= 10 hits),
		// skip the remaining catalog tail and probe only real routes extracted from the page.
		if !cand.FromPage && atomic.LoadInt32(&wafChallenges) >= 10 {
			d := int(atomic.AddInt32(&doneCount, 1))
			if onProgress != nil {
				onProgress(d, totalToProbe)
			}
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(idx int, c *probeCandidate) {
			defer wg.Done()
			defer func() {
				<-sem
				d := int(atomic.AddInt32(&doneCount, 1))
				if onProgress != nil {
					onProgress(d, totalToProbe)
				}
			}()

			useClient := clientNoRedir
			if c.Path == "/robots.txt" || c.Path == "/sitemap.xml" || c.Path == "/sitemap_index.xml" || c.Path == "/.well-known/security.txt" {
				useClient = clientFollow
			}

			var resp *http.Response
			var err error
			for attempt := 0; attempt < 2; attempt++ {
				req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, origin+c.Path, nil)
				if rErr != nil {
					return
				}
				applyDefaultHeaders(req)
				resp, err = useClient.Do(req)
				if err == nil {
					break
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(200 * time.Millisecond):
				}
			}
			if err != nil {
				if c.FromPage {
					discovered[idx] = &DiscoveredPathEntry{
						Path:     c.Path,
						Category: c.Category,
						Sources:  c.Sources,
						State:    "UNPROBED",
						Summary:  "Discovered in page source (probe timeout)",
					}
				}
				return
			}
			maxRead := int64(131_072)
			if strings.Contains(c.Path, "sitemap") {
				maxRead = 650_000
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRead))
			_ = resp.Body.Close()

			code := resp.StatusCode
			ct := strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0])
			loc := strings.TrimSpace(resp.Header.Get("Location"))
			title := extractShortTitle(body)

			if srv := strings.TrimSpace(resp.Header.Get("Server")); srv != "" && len(auxBanners) < 8 {
				mu.Lock()
				if len(auxBanners) < 8 {
					auxBanners = append(auxBanners, fmt.Sprintf("%s (%d): %s", c.Path, code, srv))
				}
				mu.Unlock()
			}
			if code >= 400 && len(body) > 0 {
				mu.Lock()
				if error404Body == "" {
					error404Body = string(body[:minInt(len(body), 20000)])
				}
				mu.Unlock()
			}

			htmlFallback := isLikelyHTMLFallback(ct, body)

			// Special handling for key index files
			switch c.Path {
			case "/robots.txt":
				cVal := code
				mu.Lock()
				pm.RobotsStatus = &cVal
				mu.Unlock()
				if code == 200 && !htmlFallback && len(strings.TrimSpace(string(body))) > 0 {
					smaps, dis, alls := parseRobotsTxt(string(body))
					mu.Lock()
					pm.SitemapsDeclared = smaps
					pm.RobotsDisallow = dis
					pm.RobotsAllow = alls
					mu.Unlock()
					discovered[idx] = &DiscoveredPathEntry{
						Path:        c.Path,
						Category:    c.Category,
						Sources:     c.Sources,
						StatusCode:  code,
						State:       "OK",
						ContentType: ct,
						SizeBytes:   len(body),
						Summary:     fmt.Sprintf("Disallow: %d, Allow: %d, Sitemap: %d", len(dis), len(alls), len(smaps)),
					}
				}
				return

			case "/sitemap.xml", "/sitemap_index.xml":
				if c.Path == "/sitemap.xml" {
					cVal := code
					mu.Lock()
					pm.SitemapStatus = &cVal
					mu.Unlock()
				}
				if code == 200 && !htmlFallback && bytesContainsTag(body) {
					pList, sList := parseSitemapXMLPaths(body, finalHost, baseDomain)
					lowHead := strings.ToLower(string(body[:minInt(len(body), 500)]))
					if len(pList) > 0 || strings.Contains(lowHead, "sitemap") || strings.Contains(lowHead, "urlset") {
						mu.Lock()
						if len(pList) > len(sitemapPaths) {
							sitemapPaths = pList
							sitemapSubs = sList
							pm.SitemapURLsCount = len(pList)
						}
						mu.Unlock()
						discovered[idx] = &DiscoveredPathEntry{
							Path:        c.Path,
							Category:    c.Category,
							Sources:     c.Sources,
							StatusCode:  code,
							State:       "OK",
							ContentType: ct,
							SizeBytes:   len(body),
							Summary:     fmt.Sprintf("XML sitemap (%d URLs)", len(pList)),
						}
					}
				}
				return

			case "/.well-known/security.txt":
				txt := string(body)
				if code == 200 && !htmlFallback && strings.Contains(strings.ToLower(txt), "contact:") {
					contacts := findAllSubmatchFirst(regexp.MustCompile(`(?im)^Contact:\s*(.+)$`), txt, 2)
					expires := findAllSubmatchFirst(regexp.MustCompile(`(?im)^Expires:\s*(.+)$`), txt, 1)
					exp := ""
					if len(expires) > 0 {
						exp = expires[0]
					}
					mu.Lock()
					pm.SecurityTxt = SecurityTxtInfo{Present: true, Contacts: contacts, Expires: exp}
					mu.Unlock()
					discovered[idx] = &DiscoveredPathEntry{
						Path:        c.Path,
						Category:    c.Category,
						Sources:     c.Sources,
						StatusCode:  code,
						State:       "OK",
						ContentType: ct,
						SizeBytes:   len(body),
						Summary:     "Contact: " + strings.Join(contacts, ", "),
					}
				}
				return
			}

			// Drop 404/410 and Soft-404 placeholders
			if isSoft404Response(base404, origin, code, loc, title, len(body), homeTitle, homeLen) && !c.FromPage {
				return
			}
			if code == 404 || code == 410 || code >= 500 {
				return
			}

			// Extra validation for strictly typed manifests (JSON / XML / Text)
			if c.ExpectKind == "json" {
				trimmed := strings.TrimSpace(string(body))
				var js any
				if code != 200 || htmlFallback || (!strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[")) || json.Unmarshal(body, &js) != nil {
					return
				}
				discovered[idx] = &DiscoveredPathEntry{
					Path:        c.Path,
					Category:    c.Category,
					Sources:     c.Sources,
					StatusCode:  code,
					State:       "OK",
					ContentType: ct,
					SizeBytes:   len(body),
					Summary:     summarizeJSONManifest(c.Path, js, len(body)),
				}
				return
			}
			if c.ExpectKind == "xml" {
				if code != 200 || htmlFallback || !bytesContainsTag(body) {
					return
				}
				discovered[idx] = &DiscoveredPathEntry{
					Path:        c.Path,
					Category:    c.Category,
					Sources:     c.Sources,
					StatusCode:  code,
					State:       "OK",
					ContentType: ct,
					SizeBytes:   len(body),
					Summary:     fmt.Sprintf("XML document (%s)", formatBytesShort(len(body))),
				}
				return
			}
			if c.ExpectKind == "text" {
				trimmed := strings.TrimSpace(string(body))
				if code != 200 || htmlFallback || len(trimmed) == 0 || strings.HasPrefix(trimmed, "<") {
					return
				}
				linesCount := len(strings.Split(trimmed, "\n"))
				discovered[idx] = &DiscoveredPathEntry{
					Path:        c.Path,
					Category:    c.Category,
					Sources:     c.Sources,
					StatusCode:  code,
					State:       "OK",
					ContentType: ct,
					SizeBytes:   len(body),
					Summary:     fmt.Sprintf("Text (%d lines, %s)", linesCount, formatBytesShort(len(body))),
				}
				return
			}

			// Regular entry points (/login, /login.php, /admin, /api, /graphql, HTML/JS pages)
			switch {
			case code >= 200 && code < 300:
				var sum string
				lowCT := strings.ToLower(ct)
				switch {
				case strings.Contains(lowCT, "json"):
					sum = fmt.Sprintf("JSON response (%s)", formatBytesShort(len(body)))
				case title != "":
					sum = fmt.Sprintf("«%s» (%s)", title, formatBytesShort(len(body)))
				default:
					sum = fmt.Sprintf("%s (%s)", orText(ct, "Reachable"), formatBytesShort(len(body)))
				}
				discovered[idx] = &DiscoveredPathEntry{
					Path:        c.Path,
					Category:    c.Category,
					Sources:     c.Sources,
					StatusCode:  code,
					State:       "OK",
					ContentType: ct,
					SizeBytes:   len(body),
					Summary:     sum,
				}

			case code >= 300 && code < 400 && loc != "":
				discovered[idx] = &DiscoveredPathEntry{
					Path:       c.Path,
					Category:   c.Category,
					Sources:    c.Sources,
					StatusCode: code,
					State:      "REDIRECT",
					Summary:    "Redirect → " + truncateEllipsis(loc, 42),
				}

			case code == 401 || code == 403 || code == 405 || code == 429:
				isWAFChallenge := code == 429 ||
					strings.EqualFold(resp.Header.Get("Cf-Mitigated"), "challenge") ||
					strings.Contains(strings.ToLower(title), "just a moment") ||
					strings.Contains(strings.ToLower(title), "attention required")
				if isWAFChallenge {
					atomic.AddInt32(&wafChallenges, 1)
					if c.FromPage {
						discovered[idx] = &DiscoveredPathEntry{
							Path:       c.Path,
							Category:   c.Category,
							Sources:    c.Sources,
							StatusCode: code,
							State:      "AUTH",
							Summary:    "Extracted from page source (protected by WAF Challenge)",
						}
					}
					return
				}
				if code == 429 || (base404.StatusCode == code && !c.FromPage) {
					return
				}
				desc := "Access restricted (HTTP 403)"
				if code == 401 {
					desc = "Authentication required (HTTP 401)"
				} else if code == 405 {
					desc = "GET method disallowed / expects POST (HTTP 405)"
				}
				discovered[idx] = &DiscoveredPathEntry{
					Path:       c.Path,
					Category:   c.Category,
					Sources:    c.Sources,
					StatusCode: code,
					State:      "AUTH",
					Summary:    desc,
				}
			}
		}(i, cand)
	}
	wg.Wait()

	// If standard /sitemap.xml was not found, check custom Sitemap URL declared in robots.txt
	if len(sitemapPaths) == 0 && len(pm.SitemapsDeclared) > 0 {
		smCand := pm.SitemapsDeclared[0]
		if u, err := url.Parse(smCand); err == nil {
			smHost := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
			if smHost == finalHost || smHost == baseDomain || strings.HasSuffix(smHost, "."+baseDomain) {
				if req, err := http.NewRequestWithContext(ctx, http.MethodGet, smCand, nil); err == nil {
					applyDefaultHeaders(req)
					if resp, err := clientFollow.Do(req); err == nil {
						body, _ := io.ReadAll(io.LimitReader(resp.Body, 650_000))
						_ = resp.Body.Close()
						code := resp.StatusCode
						pm.SitemapStatus = &code
						if resp.StatusCode == 200 && bytesContainsTag(body) {
							sitemapPaths, sitemapSubs = parseSitemapXMLPaths(body, finalHost, baseDomain)
							pm.SitemapURLsCount = len(sitemapPaths)
							discovered = append(discovered, &DiscoveredPathEntry{
								Path:       u.Path,
								Category:   "Sitemap / XML",
								Sources:    []string{"robots.txt"},
								StatusCode: 200,
								State:      "OK",
								SizeBytes:  len(body),
								Summary:    fmt.Sprintf("XML sitemap from robots.txt (%d URLs)", len(sitemapPaths)),
							})
						}
					}
				}
			}
		}
	}

	var finalDiscovered []DiscoveredPathEntry
	seenFinal := map[string]bool{}
	for _, d := range discovered {
		if d != nil && !seenFinal[d.Path] {
			seenFinal[d.Path] = true
			finalDiscovered = append(finalDiscovered, *d)
		}
	}
	// Add notable Disallow rules from robots.txt if not already listed
	for _, dis := range pm.RobotsDisallow {
		cleanDis := strings.SplitN(dis, "*", 2)[0]
		if cleanDis != "" && cleanDis != "/" && !seenFinal[cleanDis] && len(finalDiscovered) < 45 {
			seenFinal[cleanDis] = true
			finalDiscovered = append(finalDiscovered, DiscoveredPathEntry{
				Path:       dis,
				Category:   classifyPathCategory(dis),
				Sources:    []string{"robots:Disallow"},
				StatusCode: 0,
				State:      "UNPROBED",
				Summary:    "Hidden from indexing in robots.txt",
			})
		}
	}

	catPriority := func(cat string) int {
		low := strings.ToLower(cat)
		switch {
		case strings.Contains(low, "auth") || strings.Contains(low, "login") || strings.Contains(low, "register") || strings.Contains(low, "oauth") || strings.Contains(low, "oidc") || strings.Contains(low, "sso") || strings.Contains(low, "saml") || strings.Contains(low, "password") || strings.Contains(low, "jwks"):
			return 0
		case strings.Contains(low, "admin") || strings.Contains(low, "panel") || strings.Contains(low, "console") || strings.Contains(low, "database") || strings.Contains(low, "cms") || strings.Contains(low, "backoffice") || strings.Contains(low, "dashboard") || strings.Contains(low, "manage") || strings.Contains(low, "portal") || strings.Contains(low, "account") || strings.Contains(low, "profile"):
			return 1
		case strings.Contains(low, "api") || strings.Contains(low, "graphql") || strings.Contains(low, "swagger") || strings.Contains(low, "rpc") || strings.Contains(low, "server") || strings.Contains(low, "ajax") || strings.Contains(low, "webhook") || strings.Contains(low, "socket"):
			return 2
		case strings.Contains(low, "status") || strings.Contains(low, "health") || strings.Contains(low, "metric") || strings.Contains(low, "actuator") || strings.Contains(low, "monitor"):
			return 3
		case strings.Contains(low, "index") || strings.Contains(low, "sitemap") || strings.Contains(low, "security policy") || strings.Contains(low, "manifest") || strings.Contains(low, "metadata"):
			return 4
		default:
			return 5
		}
	}
	statePriority := func(st string) int {
		switch st {
		case "OK":
			return 0
		case "AUTH":
			return 1
		case "REDIRECT":
			return 2
		default:
			return 3
		}
	}

	sort.SliceStable(finalDiscovered, func(i, j int) bool {
		si, sj := statePriority(finalDiscovered[i].State), statePriority(finalDiscovered[j].State)
		if si != sj {
			return si < sj
		}
		ci, cj := catPriority(finalDiscovered[i].Category), catPriority(finalDiscovered[j].Category)
		if ci != cj {
			return ci < cj
		}
		return finalDiscovered[i].Path < finalDiscovered[j].Path
	})

	if finalDiscovered == nil {
		finalDiscovered = []DiscoveredPathEntry{}
	}
	pm.DiscoveredPaths = finalDiscovered
	pm.ActivePathsFound = len(finalDiscovered)
	return sitemapPaths, sitemapSubs, jsRoutes, auxBanners, error404Body
}

func formatBytesShort(n int) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	if n < 1024*1024 {
		return fmt.Sprintf("%.1f KB", float64(n)/1024.0)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1024.0*1024.0))
}

func summarizeJSONManifest(p string, parsed any, size int) string {
	m, ok := parsed.(map[string]any)
	if !ok {
		return fmt.Sprintf("JSON array (%s)", formatBytesShort(size))
	}
	if strings.Contains(p, "manifest") {
		if name, _ := m["name"].(string); name != "" {
			return fmt.Sprintf("PWA «%s» (%s)", truncateStr(name, 30), formatBytesShort(size))
		}
	}
	if p == "/.well-known/openid-configuration" {
		if iss, _ := m["issuer"].(string); iss != "" {
			return fmt.Sprintf("OIDC Issuer: %s", truncateStr(iss, 36))
		}
	}
	return fmt.Sprintf("JSON (%d keys, %s)", len(m), formatBytesShort(size))
}

func bytesContainsTag(b []byte) bool {
	limit := minInt(len(b), 250)
	for i := 0; i < limit; i++ {
		if b[i] == '<' {
			return true
		}
	}
	return false
}

func findAllSubmatchFirst(re *regexp.Regexp, s string, limit int) []string {
	ms := re.FindAllStringSubmatch(s, limit)
	var out []string
	for _, m := range ms {
		if len(m) > 1 {
			v := strings.TrimSpace(m[1])
			if v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// DOM parsing, external domains/trackers/SRI, and directory aggregation
// ---------------------------------------------------------------------------

var domainCategoryRules = []struct {
	Pat *regexp.Regexp
	Cat string
}{
	{regexp.MustCompile(`(?i)(google-analytics\.com|googletagmanager\.com|analytics\.google\.com)`), "Analytics (Google Analytics/GTM)"},
	{regexp.MustCompile(`(?i)(mc\.yandex\.ru|mc\.yandex\.md|metrika\.yandex)`), "Analytics (Yandex.Metrica)"},
	{regexp.MustCompile(`(?i)(top-fwz1\.mail\.ru|my\.mail\.ru)`), "Analytics (VK / Top.Mail.Ru)"},
	{regexp.MustCompile(`(?i)(clarity\.ms)`), "Analytics (Microsoft Clarity)"},
	{regexp.MustCompile(`(?i)(sentry\.io|bugsnag\.com|datadoghq\.|newrelic\.com|nr-data\.net)`), "Telemetry / Error Monitoring"},
	{regexp.MustCompile(`(?i)(hotjar\.com|mixpanel\.com|amplitude\.com|segment\.io|segment\.com|posthog\.com|plausible\.io)`), "Product Analytics"},
	{regexp.MustCompile(`(?i)(doubleclick\.net|googlesyndication\.com|googleadservices\.com)`), "Ads (Google Ads)"},
	{regexp.MustCompile(`(?i)(yandex\.ru/ads|an\.yandex\.ru|yabs\.yandex\.ru)`), "Ads (Yandex Advertising Network)"},
	{regexp.MustCompile(`(?i)(connect\.facebook\.net|facebook\.com/tr|vk\.com/rtrg|ads\.tiktok\.com|analytics\.tiktok\.com)`), "Retargeting / Social"},
	{regexp.MustCompile(`(?i)(challenges\.cloudflare\.com)`), "CAPTCHA (Cloudflare Turnstile)"},
	{regexp.MustCompile(`(?i)(hcaptcha\.com)`), "CAPTCHA (hCaptcha)"},
	{regexp.MustCompile(`(?i)(recaptcha\.net|google\.com/recaptcha)`), "CAPTCHA (Google reCAPTCHA)"},
	{regexp.MustCompile(`(?i)(smartcaptcha\.yandexcloud\.net|captcha-api\.yandex\.ru)`), "CAPTCHA (Yandex SmartCaptcha)"},
	{regexp.MustCompile(`(?i)(fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|fontawesome\.com)`), "Fonts / Icons"},
	{regexp.MustCompile(`(?i)(cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|ajax\.googleapis\.com|code\.jquery\.com)`), "Public JS CDN"},
	{regexp.MustCompile(`(?i)(cloudfront\.net|akamaized\.net|fastly\.net|b-cdn\.net|gcdn\.co|yastatic\.net|yandex\.st|gstatic\.com|twimg\.com|ytimg\.com)`), "CDN / Static Assets"},
	{regexp.MustCompile(`(?i)(youtube\.com|youtube-nocookie\.com|vimeo\.com|rutube\.ru|vkvideo\.ru)`), "Video / Media"},
	{regexp.MustCompile(`(?i)(maps\.googleapis\.com|api-maps\.yandex\.ru)`), "Maps / Geo API"},
	{regexp.MustCompile(`(?i)(stripe\.com|paypal\.com|yoomoney\.ru|yookassa\.ru|cloudpayments\.ru)`), "Payments / Acquiring"},
}

func classifyExternalDomain(domain, sampleURL, baseDomain string) string {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	if d == baseDomain || strings.HasSuffix(d, "."+baseDomain) {
		return "Subdomain (1st-party)"
	}
	probe := d + " " + strings.ToLower(sampleURL)
	for _, r := range domainCategoryRules {
		if r.Pat.MatchString(probe) {
			return r.Cat
		}
	}
	return "External Service / API (3rd-party)"
}

func normalizeDirectorySection(p string) string {
	clean := p
	if idx := strings.IndexAny(clean, "?#"); idx >= 0 {
		clean = clean[:idx]
	}
	clean = strings.TrimSpace(clean)
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	var parts []string
	for _, seg := range strings.Split(clean, "/") {
		if seg != "" && seg != "*" {
			parts = append(parts, seg)
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	// Do not turn single root-level files (/favicon.ico, /login.php) into fake directories:
	// pages are already shown in DiscoveredPaths, and root icons should not clutter the directory map.
	if len(parts) == 1 && strings.Contains(parts[0], ".") && !strings.HasSuffix(p, "/") {
		return ""
	}
	return "/" + parts[0] + "/"
}

var (
	reTitleTag   = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	reHTMLTag    = regexp.MustCompile(`(?is)<(script|link|iframe|frame|embed|object|form|img|source|video|audio|a)\b([^>]*)>`)
	reHTMLAttr   = regexp.MustCompile(`([a-zA-Z0-9_:\-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	reInlineCode = regexp.MustCompile(`(?is)<(?:script|style)\b[^>]*>(.*?)</(?:script|style)>`)
	reInlineURL  = regexp.MustCompile(`(?:https?|wss?)://[a-zA-Z0-9.\-_]+(?::\d+)?(?:/[^\s"'<>\\){}\]]*)?`)
)

func parseTagAttrs(attrBlob string) map[string]string {
	attrs := make(map[string]string)
	for _, m := range reHTMLAttr.FindAllStringSubmatch(attrBlob, -1) {
		key := strings.ToLower(m[1])
		val := m[2]
		if val == "" {
			val = m[3]
		}
		if val == "" {
			val = m[4]
		}
		attrs[key] = html.UnescapeString(strings.TrimSpace(val))
	}
	return attrs
}

type domParseResult struct {
	ExtEntries        []ExternalDomainEntry
	AnchorDomains     []string
	FirstPartySubs    []string
	HTMLRoutes        []string
	InlineJSRoutes    []string
	InlineJSBlob      string
	LocalScriptURLs   []string
	Subresources      []rawWaterfallTarget
	InternalAllPaths  []struct{ Path, Src string }
	Forms             []string
	ScriptsWithoutSRI int
	ScriptsWithSRI    int
	PageTitle         string
}

func parseInitialDOM(htmlBody, finalURL string, headers map[string]string) domParseResult {
	res := domParseResult{
		ExtEntries:     []ExternalDomainEntry{},
		AnchorDomains:  []string{},
		FirstPartySubs: []string{},
		Forms:          []string{},
	}
	baseU, err := url.Parse(finalURL)
	if err != nil {
		return res
	}
	selfHost := strings.TrimSuffix(strings.ToLower(baseU.Hostname()), ".")
	baseDom := RegisteredDomainGuess(selfHost)

	type domTrack struct {
		types   map[string]bool
		count   int
		sriList []bool
		sample  string
	}
	tracker := make(map[string]*domTrack)
	anchorSet := make(map[string]bool)
	firstPartySet := make(map[string]bool)
	seenForms := make(map[string]bool)
	seenHTMLRoutes := make(map[string]bool)
	seenLocalScripts := make(map[string]bool)

	registerURL := func(rawURL, usage string, hasSRI *bool) {
		rawURL = strings.Trim(strings.TrimSpace(rawURL), `'"`)
		if rawURL == "" {
			return
		}
		low := strings.ToLower(rawURL)
		for _, pfx := range []string{"data:", "javascript:", "mailto:", "tel:", "blob:", "#"} {
			if strings.HasPrefix(low, pfx) {
				return
			}
		}
		rel, err := url.Parse(rawURL)
		if err != nil {
			return
		}
		resolved := baseU.ResolveReference(rel)
		sch := strings.ToLower(resolved.Scheme)
		if sch != "http" && sch != "https" && sch != "ws" && sch != "wss" {
			return
		}
		host := strings.TrimSuffix(strings.ToLower(resolved.Hostname()), ".")
		if host == "" {
			return
		}

		if (host == baseDom || strings.HasSuffix(host, "."+baseDom)) && host != selfHost {
			firstPartySet[host] = true
		}

		// Collect page subresources for Network Waterfall (similar to browser DevTools Network tab)
		switch usage {
		case "script":
			res.Subresources = append(res.Subresources, rawWaterfallTarget{
				URL:          resolved.String(),
				ResourceType: "script",
				Initiator:    "parser:<script>",
				IsFirstParty: host == selfHost,
			})
		case "style/font":
			rType := "style"
			lowPath := strings.ToLower(resolved.Path)
			if strings.HasSuffix(lowPath, ".js") || strings.HasSuffix(lowPath, ".mjs") {
				rType = "script"
			} else if strings.HasSuffix(lowPath, ".woff") || strings.HasSuffix(lowPath, ".woff2") || strings.HasSuffix(lowPath, ".ttf") {
				rType = "font"
			}
			res.Subresources = append(res.Subresources, rawWaterfallTarget{
				URL:          resolved.String(),
				ResourceType: rType,
				Initiator:    "parser:<link>",
				IsFirstParty: host == selfHost,
			})
			if rType == "script" && host == selfHost && !seenLocalScripts[resolved.String()] {
				seenLocalScripts[resolved.String()] = true
				res.LocalScriptURLs = append(res.LocalScriptURLs, resolved.String())
			}
		case "manifest":
			res.Subresources = append(res.Subresources, rawWaterfallTarget{
				URL:          resolved.String(),
				ResourceType: "manifest",
				Initiator:    "parser:<link>",
				IsFirstParty: host == selfHost,
			})
		case "iframe":
			res.Subresources = append(res.Subresources, rawWaterfallTarget{
				URL:          resolved.String(),
				ResourceType: "iframe",
				Initiator:    "parser:<iframe>",
				IsFirstParty: host == selfHost,
			})
		case "media/img":
			res.Subresources = append(res.Subresources, rawWaterfallTarget{
				URL:          resolved.String(),
				ResourceType: "media",
				Initiator:    "parser:<img>",
				IsFirstParty: host == selfHost,
			})
		}

		if host == selfHost {
			p := resolved.Path
			if p == "" {
				p = "/"
			}
			if usage == "script" && !seenLocalScripts[resolved.String()] {
				seenLocalScripts[resolved.String()] = true
				res.LocalScriptURLs = append(res.LocalScriptURLs, resolved.String())
			}
			if p != "/" {
				srcLabel := "HTML Route"
				if usage == "script" || usage == "style/font" || usage == "media/img" || usage == "asset" {
					srcLabel = "HTML Asset"
				} else if !isStaticAssetPath(p) && !seenHTMLRoutes[p] {
					seenHTMLRoutes[p] = true
					res.HTMLRoutes = append(res.HTMLRoutes, p)
				}
				res.InternalAllPaths = append(res.InternalAllPaths, struct{ Path, Src string }{p, srcLabel})
			}
			return
		}

		if usage == "a-link" {
			if host != selfHost && !strings.HasSuffix(host, "."+baseDom) {
				anchorSet[host] = true
			}
			return
		}

		if usage == "script" && hasSRI != nil {
			if *hasSRI {
				res.ScriptsWithSRI++
			} else {
				res.ScriptsWithoutSRI++
			}
		}

		rec, ok := tracker[host]
		if !ok {
			rec = &domTrack{types: make(map[string]bool), sample: resolved.String()}
			tracker[host] = rec
		}
		rec.types[usage] = true
		rec.count++
		if hasSRI != nil {
			rec.sriList = append(rec.sriList, *hasSRI)
		}
	}

	if htmlBody != "" {
		if m := reTitleTag.FindStringSubmatch(htmlBody); len(m) > 1 {
			ws := regexp.MustCompile(`\s+`)
			cleanT := strings.TrimSpace(ws.ReplaceAllString(html.UnescapeString(m[1]), " "))
			if cleanT != "" {
				res.PageTitle = truncateStr(cleanT, 110)
			}
		}

		for _, tm := range reHTMLTag.FindAllStringSubmatch(htmlBody, 5000) {
			tag := strings.ToLower(tm[1])
			attrs := parseTagAttrs(tm[2])

			switch tag {
			case "script":
				if src := attrs["src"]; src != "" {
					sri := strings.TrimSpace(attrs["integrity"]) != ""
					registerURL(src, "script", &sri)
				}
			case "link":
				if href := attrs["href"]; href != "" {
					rel := strings.ToLower(attrs["rel"])
					switch {
					case strings.Contains(rel, "preconnect") || strings.Contains(rel, "dns-prefetch"):
						registerURL(href, "preconnect", nil)
					case strings.Contains(rel, "manifest"):
						registerURL(href, "manifest", nil)
					case strings.Contains(rel, "stylesheet") || strings.Contains(rel, "preload") || strings.Contains(rel, "font"):
						registerURL(href, "style/font", nil)
					default:
						registerURL(href, "asset", nil)
					}
				}
			case "iframe", "frame", "embed", "object":
				u := attrs["src"]
				if u == "" {
					u = attrs["data"]
				}
				if u != "" {
					registerURL(u, "iframe", nil)
				}
			case "form":
				act := attrs["action"]
				if act == "" {
					act = "/"
				}
				method := strings.ToUpper(strings.TrimSpace(attrs["method"]))
				if method == "" {
					method = "GET"
				}
				fDesc := method + " " + act
				if rel, err := url.Parse(act); err == nil {
					rU := baseU.ResolveReference(rel)
					if strings.EqualFold(rU.Hostname(), selfHost) {
						p := rU.Path
						if p == "" {
							p = "/"
						}
						fDesc = method + " " + p
						if p != "/" && !seenHTMLRoutes[p] {
							seenHTMLRoutes[p] = true
							res.HTMLRoutes = append(res.HTMLRoutes, p)
						}
					} else {
						fDesc = method + " " + truncateStr(rU.String(), 70)
					}
				}
				if !seenForms[fDesc] && len(res.Forms) < 12 {
					seenForms[fDesc] = true
					res.Forms = append(res.Forms, fDesc)
				}
				if attrs["action"] != "" {
					registerURL(attrs["action"], "form-action", nil)
				}
			case "img", "source", "video", "audio":
				if src := attrs["src"]; src != "" {
					registerURL(src, "media/img", nil)
				}
				if poster := attrs["poster"]; poster != "" {
					registerURL(poster, "media/img", nil)
				}
				if srcset := attrs["srcset"]; srcset != "" {
					for _, cand := range strings.Split(srcset, ",") {
						fields := strings.Fields(cand)
						if len(fields) > 0 {
							registerURL(fields[0], "media/img", nil)
						}
					}
				}
			case "a":
				if href := attrs["href"]; href != "" {
					registerURL(href, "a-link", nil)
				}
			}
		}

		var inlineChunks []string
		for _, im := range reInlineCode.FindAllStringSubmatch(htmlBody, 500) {
			if len(im) > 1 && strings.TrimSpace(im[1]) != "" {
				inlineChunks = append(inlineChunks, im[1])
			}
		}
		inlineBlob := strings.Join(inlineChunks, "\n")
		if len(inlineBlob) > 250000 {
			inlineBlob = inlineBlob[:250000]
		}

		ignoredDocHosts := map[string]bool{
			"www.w3.org": true, "schemas.xmlsoap.org": true, "schema.org": true, "ogp.me": true,
		}
		for _, u := range reInlineURL.FindAllString(inlineBlob, 400) {
			uClean := strings.TrimRight(u, ".,;:")
			pu, err := url.Parse(uClean)
			if err != nil {
				continue
			}
			h := strings.TrimSuffix(strings.ToLower(pu.Hostname()), ".")
			if h == "" || ignoredDocHosts[h] {
				continue
			}
			tag := "inline-js/api"
			if strings.EqualFold(pu.Scheme, "ws") || strings.EqualFold(pu.Scheme, "wss") {
				tag = "websocket"
			}
			registerURL(uClean, tag, nil)
		}

		res.InlineJSBlob = inlineBlob
		res.InlineJSRoutes = extractRoutesFromJSCode(inlineBlob)
	}

	// CSP sources
	var csp string
	for k, v := range headers {
		if strings.EqualFold(k, "content-security-policy") {
			csp = v
			break
		}
	}
	if csp != "" {
		allowedDirs := map[string]bool{
			"script-src": true, "script-src-elem": true, "connect-src": true,
			"frame-src": true, "img-src": true, "font-src": true, "form-action": true, "report-uri": true,
		}
		for _, chunk := range strings.Split(csp, ";") {
			parts := strings.Fields(chunk)
			if len(parts) == 0 {
				continue
			}
			dName := strings.ToLower(parts[0])
			if !allowedDirs[dName] {
				continue
			}
			for _, tok := range parts[1:] {
				if strings.HasPrefix(tok, "'") || tok == "*" || tok == "data:" || tok == "blob:" || tok == "https:" || tok == "http:" || tok == "wss:" {
					continue
				}
				cand := tok
				if !strings.Contains(cand, "://") {
					cand = "https://" + cand
				}
				pu, err := url.Parse(strings.ReplaceAll(cand, "*.", ""))
				if err != nil {
					continue
				}
				h := strings.TrimSuffix(strings.ToLower(pu.Hostname()), ".")
				if h != "" && strings.Contains(h, ".") && h != selfHost {
					if h == baseDom || strings.HasSuffix(h, "."+baseDom) {
						firstPartySet[h] = true
					}
					dispH := h
					if strings.Contains(tok, "*.") {
						dispH = "*." + h
					}
					rec, ok := tracker[dispH]
					if !ok {
						rec = &domTrack{types: make(map[string]bool), sample: tok}
						tracker[dispH] = rec
					}
					rec.types["csp:"+strings.TrimSuffix(dName, "-src")] = true
					rec.count++
				}
			}
		}
	}

	priorityOrder := map[string]int{
		"script": 0, "websocket": 1, "form-action": 2, "iframe": 3, "inline-js/api": 4, "preconnect": 5,
	}
	typeRank := func(t string) int {
		if r, ok := priorityOrder[t]; ok {
			return r
		}
		return 9
	}

	for dom, info := range tracker {
		cleanDom := strings.TrimPrefix(dom, "*.")
		cat := classifyExternalDomain(cleanDom, info.sample, baseDom)
		types := make([]string, 0, len(info.types))
		for t := range info.types {
			types = append(types, t)
		}
		sort.Slice(types, func(i, j int) bool {
			ri, rj := typeRank(types[i]), typeRank(types[j])
			if ri != rj {
				return ri < rj
			}
			return types[i] < types[j]
		})
		sriOK := len(info.sriList) > 0
		for _, b := range info.sriList {
			if !b {
				sriOK = false
				break
			}
		}
		res.ExtEntries = append(res.ExtEntries, ExternalDomainEntry{
			Domain:       dom,
			Category:     cat,
			UsageTypes:   types,
			RefCount:     info.count,
			SRIProtected: sriOK,
			SampleURL:    truncateStr(info.sample, 80),
		})
	}
	sort.Slice(res.ExtEntries, func(i, j int) bool {
		minRank := func(ts []string) int {
			best := 99
			for _, t := range ts {
				if r := typeRank(t); r < best {
					best = r
				}
			}
			return best
		}
		ri, rj := minRank(res.ExtEntries[i].UsageTypes), minRank(res.ExtEntries[j].UsageTypes)
		if ri != rj {
			return ri < rj
		}
		if res.ExtEntries[i].RefCount != res.ExtEntries[j].RefCount {
			return res.ExtEntries[i].RefCount > res.ExtEntries[j].RefCount
		}
		return res.ExtEntries[i].Domain < res.ExtEntries[j].Domain
	})

	for d := range anchorSet {
		res.AnchorDomains = append(res.AnchorDomains, d)
	}
	sort.Strings(res.AnchorDomains)
	if len(res.AnchorDomains) > 30 {
		res.AnchorDomains = res.AnchorDomains[:30]
	}

	for s := range firstPartySet {
		res.FirstPartySubs = append(res.FirstPartySubs, s)
	}
	sort.Strings(res.FirstPartySubs)
	return res
}

func buildDirectorySections(
	internalAll []struct{ Path, Src string },
	jsRoutes, robotsDisallow, robotsAllow, sitemapPaths []string,
) []PathSectionEntry {
	all := append([]struct{ Path, Src string }{}, internalAll...)
	for _, jr := range jsRoutes {
		all = append(all, struct{ Path, Src string }{jr, "JS Bundle"})
	}
	for _, d := range robotsDisallow {
		all = append(all, struct{ Path, Src string }{d, "robots:Disallow"})
	}
	for _, a := range robotsAllow {
		all = append(all, struct{ Path, Src string }{a, "robots:Allow"})
	}
	for _, sm := range sitemapPaths {
		all = append(all, struct{ Path, Src string }{sm, "sitemap.xml"})
	}

	type secAcc struct {
		sources []string
		seen    map[string]bool
		sample  string
	}
	secMap := make(map[string]*secAcc)
	for _, pp := range all {
		pfx := normalizeDirectorySection(pp.Path)
		if pfx == "" || pfx == "/" {
			continue
		}
		acc, ok := secMap[pfx]
		if !ok {
			acc = &secAcc{seen: make(map[string]bool), sample: truncateStr(pp.Path, 68)}
			secMap[pfx] = acc
		}
		hasS := false
		for _, s := range acc.sources {
			if s == pp.Src {
				hasS = true
				break
			}
		}
		if !hasS {
			acc.sources = append(acc.sources, pp.Src)
		}
		acc.seen[truncateStr(pp.Path, 120)] = true
		if len(pp.Path) > len(acc.sample) && len(acc.sample) < 12 {
			acc.sample = truncateStr(pp.Path, 68)
		}
	}

	sections := make([]PathSectionEntry, 0, len(secMap))
	for pfx, acc := range secMap {
		sections = append(sections, PathSectionEntry{
			Prefix:     pfx,
			Sources:    acc.sources,
			URLCount:   len(acc.seen),
			SamplePath: acc.sample,
		})
	}
	sort.Slice(sections, func(i, j int) bool {
		if sections[i].URLCount != sections[j].URLCount {
			return sections[i].URLCount > sections[j].URLCount
		}
		return sections[i].Prefix < sections[j].Prefix
	})
	if len(sections) > 25 {
		sections = sections[:25]
	}
	return sections
}

// ---------------------------------------------------------------------------
// OWASP security headers, Cookies, and main HTTP pipeline
// ---------------------------------------------------------------------------

func ParseSetCookieAudit(rawCookies []string) []CookieAudit {
	out := []CookieAudit{}
	for _, raw := range rawCookies {
		var parts []string
		for _, p := range strings.Split(raw, ";") {
			p = strings.TrimSpace(p)
			if p != "" {
				parts = append(parts, p)
			}
		}
		if len(parts) == 0 || !strings.Contains(parts[0], "=") {
			continue
		}
		name := strings.TrimSpace(strings.SplitN(parts[0], "=", 2)[0])
		secure, httponly := false, false
		samesite := ""
		for _, attr := range parts[1:] {
			low := strings.ToLower(attr)
			switch {
			case low == "secure":
				secure = true
			case low == "httponly":
				httponly = true
			case strings.HasPrefix(low, "samesite="):
				samesite = strings.TrimSpace(strings.SplitN(attr, "=", 2)[1])
			}
		}
		status := "FAIL"
		if secure && httponly && samesite != "" {
			status = "OK"
		} else if secure && (httponly || samesite != "") {
			status = "WARN"
		}
		out = append(out, CookieAudit{
			Name:     truncateStr(name, 36),
			Secure:   secure,
			HttpOnly: httponly,
			SameSite: samesite,
			Status:   status,
		})
	}
	return out
}

func EvaluateSecurityHeaders(headers map[string]string, isHTTPS bool, errorBanner string) []HeaderCheck {
	lh := make(map[string]string, len(headers))
	for k, v := range headers {
		lh[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	checks := []HeaderCheck{}

	hsts := lh["strict-transport-security"]
	if !isHTTPS {
		checks = append(checks, HeaderCheck{"Strict-Transport-Security", "FAIL", "Missing (HTTP)", "Site runs without HTTPS", -20})
	} else if hsts != "" {
		maxAge := 0
		if m := regexp.MustCompile(`(?i)max-age\s*=\s*(\d+)`).FindStringSubmatch(hsts); len(m) > 1 {
			maxAge, _ = strconv.Atoi(m[1])
		}
		if maxAge >= 15552000 {
			note := fmt.Sprintf("max-age=%d", maxAge)
			if strings.Contains(strings.ToLower(hsts), "includesubdomains") {
				note += ", includeSubDomains"
			}
			checks = append(checks, HeaderCheck{"Strict-Transport-Security", "OK", truncateStr(hsts, 56), note, 0})
		} else {
			checks = append(checks, HeaderCheck{"Strict-Transport-Security", "WARN", truncateStr(hsts, 56), fmt.Sprintf("Short max-age (%d < 15552000)", maxAge), -5})
		}
	} else {
		checks = append(checks, HeaderCheck{"Strict-Transport-Security", "FAIL", "Missing", "No protection against SSL-stripping", -12})
	}

	csp := lh["content-security-policy"]
	if csp != "" {
		var weak []string
		lowCSP := strings.ToLower(csp)
		for _, tok := range []string{"'unsafe-inline'", "'unsafe-eval'"} {
			if strings.Contains(lowCSP, tok) {
				weak = append(weak, tok)
			}
		}
		if len(weak) > 0 {
			checks = append(checks, HeaderCheck{"Content-Security-Policy", "WARN", truncateEllipsis(csp, 56), "Weakened by directives: " + strings.Join(weak, ", "), -4})
		} else {
			checks = append(checks, HeaderCheck{"Content-Security-Policy", "OK", truncateEllipsis(csp, 56), "Strict content source policy", 0})
		}
	} else {
		checks = append(checks, HeaderCheck{"Content-Security-Policy", "FAIL", "Missing", "No browser isolation against XSS scripts", -15})
	}

	xcto := lh["x-content-type-options"]
	if strings.EqualFold(xcto, "nosniff") {
		checks = append(checks, HeaderCheck{"X-Content-Type-Options", "OK", xcto, "MIME-sniffing protection active", 0})
	} else {
		val := xcto
		if val == "" {
			val = "Missing"
		}
		checks = append(checks, HeaderCheck{"X-Content-Type-Options", "FAIL", val, "Recommended: 'nosniff'", -6})
	}

	xfo := lh["x-frame-options"]
	hasFA := csp != "" && strings.Contains(strings.ToLower(csp), "frame-ancestors")
	if hasFA || strings.EqualFold(xfo, "DENY") || strings.EqualFold(xfo, "SAMEORIGIN") {
		val := xfo
		if hasFA {
			if xfo == "" {
				val = "CSP frame-ancestors (without XFO)"
			} else {
				val = "CSP frame-ancestors (" + xfo + ")"
			}
		}
		checks = append(checks, HeaderCheck{"Clickjacking (XFO / CSP)", "OK", truncateStr(val, 56), "Protection against iframe embedding active", 0})
	} else {
		val := xfo
		if val == "" {
			val = "Missing"
		}
		checks = append(checks, HeaderCheck{"Clickjacking (XFO / CSP)", "FAIL", val, "Missing X-Frame-Options or frame-ancestors", -8})
	}

	ref := lh["referrer-policy"]
	if ref != "" {
		lowRef := strings.ToLower(ref)
		if lowRef == "unsafe-url" || lowRef == "no-referrer-when-downgrade" {
			checks = append(checks, HeaderCheck{"Referrer-Policy", "WARN", ref, "Possible URL leakage in outbound requests", -4})
		} else {
			checks = append(checks, HeaderCheck{"Referrer-Policy", "OK", ref, "Referer policy configured", 0})
		}
	} else {
		checks = append(checks, HeaderCheck{"Referrer-Policy", "WARN", "Missing", "Recommended: strict-origin-when-cross-origin", -4})
	}

	perm := lh["permissions-policy"]
	if perm != "" {
		checks = append(checks, HeaderCheck{"Permissions-Policy", "OK", truncateEllipsis(perm, 56), "Sensitive browser APIs restricted", 0})
	} else {
		checks = append(checks, HeaderCheck{"Permissions-Policy", "WARN", "Missing", "Camera/mic/geo APIs are not restricted", -4})
	}

	if coop := lh["cross-origin-opener-policy"]; coop != "" {
		checks = append(checks, HeaderCheck{"Cross-Origin-Opener-Policy", "OK", coop, "window.opener isolation active", 0})
	} else {
		checks = append(checks, HeaderCheck{"Cross-Origin-Opener-Policy", "INFO", "Missing", "Optional: 'same-origin'", -2})
	}

	if acao := lh["access-control-allow-origin"]; acao != "" {
		acac := strings.ToLower(lh["access-control-allow-credentials"])
		if acao == "*" && acac == "true" {
			checks = append(checks, HeaderCheck{"CORS Policy", "FAIL", "ACAO=*, Credentials=true", "Dangerous CORS combination", -12})
		} else if acao == "*" {
			checks = append(checks, HeaderCheck{"CORS Policy", "INFO", "ACAO: *", "Public CORS for open resources", 0})
		} else {
			checks = append(checks, HeaderCheck{"CORS Policy", "OK", "ACAO: " + truncateStr(acao, 44), "Explicit CORS origin", 0})
		}
	}

	reVer := regexp.MustCompile(`/\d+\.\d+`)
	var exposed []string
	if srv := lh["server"]; reVer.MatchString(srv) {
		exposed = append(exposed, "Server: "+srv)
	}
	if errorBanner != "" && reVer.MatchString(errorBanner) {
		exposed = append(exposed, "404: "+errorBanner)
	}
	for _, leak := range []string{"x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-runtime"} {
		if v := lh[leak]; v != "" {
			exposed = append(exposed, leak+": "+v)
		}
	}
	if len(exposed) > 0 {
		checks = append(checks, HeaderCheck{"Server Version Disclosure", "WARN", truncateStr(strings.Join(exposed, "; "), 56), "Software versions exposed (server_tokens off)", -5})
	} else {
		checks = append(checks, HeaderCheck{"Server Version Disclosure", "OK", "Hidden", "Version numbers hidden", 0})
	}

	return checks
}

func AuditHTTP(
	ctx context.Context,
	hostname, baseDomain string,
	port int,
	basePath string,
	cnames []string,
	ipIntel []IpIntel,
	proxy *ProxyConfig,
	timeout time.Duration,
	onPathProgress func(done, total int),
) HttpReport {
	rep := HttpReport{
		Redirects:          []RedirectHop{},
		RawHeaders:         make(map[string]string),
		StackSignals:       []string{},
		ProtectionDetected: []ProtectionHit{},
		PathMap: SitePathMap{
			DiscoveredPaths:  []DiscoveredPathEntry{},
			RobotsDisallow:   []string{},
			RobotsAllow:      []string{},
			SitemapsDeclared: []string{},
			Forms:            []string{},
			Sections:         []PathSectionEntry{},
		},
		ExternalDomains:      []ExternalDomainEntry{},
		ExternalLinksDomains: []string{},
		FirstPartySubdomains: []string{},
		HeaderChecks:         []HeaderCheck{},
		Cookies:              []CookieAudit{},
	}

	var auxBanners []string

	if port == 80 || port == 443 {
		t80 := timeout
		if t80 > 5*time.Second {
			t80 = 5 * time.Second
		}
		c80 := NewHTTPClient(proxy, t80, true, false)
		req80, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+hostname+"/", nil)
		if err == nil {
			applyDefaultHeaders(req80)
			t0 := time.Now()
			if r80, err := c80.Do(req80); err == nil {
				dt := roundMS(time.Since(t0))
				_, _ = io.Copy(io.Discard, io.LimitReader(r80.Body, 4096))
				_ = r80.Body.Close()
				loc := r80.Header.Get("Location")
				if srv := r80.Header.Get("Server"); srv != "" {
					auxBanners = append(auxBanners, "port 80: "+srv)
				}
				isRedir := r80.StatusCode == 301 || r80.StatusCode == 302 || r80.StatusCode == 307 || r80.StatusCode == 308
				if isRedir && strings.HasPrefix(strings.ToLower(loc), "https://") {
					rep.HTTPSEnforced = true
				}
				if port == 443 && isRedir {
					rep.Redirects = append(rep.Redirects, RedirectHop{
						URL:        "http://" + hostname + "/",
						StatusCode: r80.StatusCode,
						LatencyMS:  dt,
						Server:     r80.Header.Get("Server"),
						Via:        r80.Header.Get("Via"),
						Location:   loc,
					})
				}
			}
		}
		c80.CloseIdleConnections()
	}

	scheme := "https"
	if port == 80 {
		scheme = "http"
	}
	portSuffix := ""
	if port != 80 && port != 443 {
		portSuffix = ":" + strconv.Itoa(port)
	}
	currentURL := fmt.Sprintf("%s://%s%s%s", scheme, hostname, portSuffix, basePath)

	client := NewHTTPClient(proxy, timeout, true, false)
	defer client.CloseIdleConnections()

	tTotal := time.Now()
	var finalResp *http.Response
	var finalBody []byte
	var finalReqURL string
	var finalDocTiming NetTimingBreakdown
	var allSetCookies []string

	for step := 0; step < 8; step++ {
		tr := DoTracedGET(ctx, client, currentURL, 450_000)
		if tr.Err != nil || tr.Resp == nil {
			if tr.Err != nil {
				rep.Error = tr.Err.Error()
			} else {
				rep.Error = "connection aborted"
			}
			return rep
		}
		resp := tr.Resp
		hopMS := tr.Timing.TotalMS
		allSetCookies = append(allSetCookies, resp.Header.Values("Set-Cookie")...)

		loc := resp.Header.Get("Location")
		rep.Redirects = append(rep.Redirects, RedirectHop{
			URL:        currentURL,
			StatusCode: resp.StatusCode,
			LatencyMS:  hopMS,
			Server:     resp.Header.Get("Server"),
			Via:        resp.Header.Get("Via"),
			Location:   loc,
		})

		isRedir := resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308
		if isRedir && loc != "" && step < 7 {
			baseU, err1 := url.Parse(currentURL)
			relU, err2 := url.Parse(loc)
			if err1 == nil && err2 == nil {
				currentURL = baseU.ResolveReference(relU).String()
				continue
			}
		}

		finalResp = resp
		finalBody = tr.Body
		finalReqURL = currentURL
		finalDocTiming = tr.Timing
		break
	}

	rep.TotalLatencyMS = roundMS(time.Since(tTotal))
	if finalResp == nil {
		rep.Error = "No final HTTP response received"
		return rep
	}

	rep.Reachable = true
	rep.FinalURL = finalReqURL
	rep.StatusCode = finalResp.StatusCode
	rep.HTTPVersion = finalResp.Proto
	for k, vals := range finalResp.Header {
		rep.RawHeaders[strings.ToLower(k)] = strings.Join(vals, ", ")
	}

	altSvc := strings.ToLower(finalResp.Header.Get("Alt-Svc"))
	rep.HTTP3Advertised = strings.Contains(altSvc, "h3=") || strings.Contains(altSvc, "h3-29=")

	parsedFinal, _ := url.Parse(finalReqURL)
	finalHost := hostname
	origin := scheme + "://" + hostname + portSuffix
	if parsedFinal != nil && parsedFinal.Hostname() != "" {
		finalHost = strings.TrimSuffix(strings.ToLower(parsedFinal.Hostname()), ".")
		origin = parsedFinal.Scheme + "://" + parsedFinal.Host
	}

	bodyText := ""
	ctype := strings.ToLower(finalResp.Header.Get("Content-Type"))
	if ctype == "" || strings.Contains(ctype, "html") || strings.Contains(ctype, "xml") || strings.Contains(ctype, "text") {
		bodyText = string(finalBody)
	}

	// 1. Parse homepage DOM, extract waterfall subresources and inline scripts
	domRes := parseInitialDOM(bodyText, finalReqURL, rep.RawHeaders)
	rep.ExternalDomains = domRes.ExtEntries
	rep.ExternalLinksDomains = domRes.AnchorDomains
	rep.PathMap.Forms = domRes.Forms
	rep.ScriptsWithoutSRI = domRes.ScriptsWithoutSRI
	rep.ScriptsWithSRI = domRes.ScriptsWithSRI
	rep.PageTitle = domRes.PageTitle

	// 2. Network Inspector (Network Waterfall) + reverse engineering of client JS modules and API calls
	netRep, extractedJSRoutes, jsScanned := BuildNetworkInspectorAndJSReverse(
		ctx,
		proxy,
		timeout,
		finalReqURL,
		finalResp,
		finalBody,
		finalDocTiming,
		domRes.Subresources,
		domRes.InlineJSBlob,
		domRes.Forms,
		nil,
	)
	rep.NetworkInspector = netRep

	// 3. Probe 180 endpoint signatures + routes from HTML and reconstructed JS calls
	homeShortTitle := extractShortTitle(finalBody)
	sitemapPaths, sitemapSubs, jsRoutes, defBanners, error404Body := runReconPathsAndJS(
		ctx,
		proxy,
		timeout,
		origin,
		finalHost,
		baseDomain,
		homeShortTitle,
		len(finalBody),
		domRes.HTMLRoutes,
		extractedJSRoutes,
		jsScanned,
		domRes.InlineJSRoutes,
		&rep.PathMap,
		onPathProgress,
	)
	auxBanners = append(auxBanners, defBanners...)

	rep.PathMap.Sections = buildDirectorySections(
		domRes.InternalAllPaths,
		jsRoutes,
		rep.PathMap.RobotsDisallow,
		rep.PathMap.RobotsAllow,
		sitemapPaths,
	)

	rep.ServerForensics = AnalyzeServerForensics(rep.RawHeaders, rep.Redirects, auxBanners, error404Body)
	rep.StackSignals = DetectPassiveStack(rep.RawHeaders, allSetCookies, bodyText)
	rep.ProtectionDetected = DetectPassiveProtection(rep.RawHeaders, allSetCookies, cnames, ipIntel)

	subMerge := map[string]bool{}
	for _, s := range domRes.FirstPartySubs {
		subMerge[s] = true
	}
	for _, s := range sitemapSubs {
		subMerge[s] = true
	}
	for s := range subMerge {
		rep.FirstPartySubdomains = append(rep.FirstPartySubdomains, s)
	}
	sort.Strings(rep.FirstPartySubdomains)

	isHTTPSFinal := strings.HasPrefix(strings.ToLower(finalReqURL), "https://")
	rep.HeaderChecks = EvaluateSecurityHeaders(rep.RawHeaders, isHTTPSFinal, rep.ServerForensics.ErrorPageBanner)
	rep.Cookies = ParseSetCookieAudit(allSetCookies)

	return rep
}

// ---------------------------------------------------------------------------
// Overall scoring (0..100, A+..F) and hardening recommendations
// ---------------------------------------------------------------------------

func ComputeScoreAndRecommendations(audit *FullAuditReport) {
	score := 100
	var recs []string
	seenRec := map[string]bool{}
	addRec := func(r string) {
		if r != "" && !seenRec[r] {
			seenRec[r] = true
			recs = append(recs, r)
		}
	}

	if !audit.TLS.Available {
		score -= 35
		addRec("Enable HTTPS (TLS 1.2 / TLS 1.3) with a trusted certificate.")
	} else {
		if !audit.TLS.Trusted {
			score -= 25
			errMsg := audit.TLS.TrustError
			if errMsg == "" {
				errMsg = "certificate not trusted"
			}
			addRec(fmt.Sprintf("Fix TLS trust chain (%s).", errMsg))
		}
		if audit.TLS.Protocol == "TLSv1" || audit.TLS.Protocol == "TLSv1.1" || audit.TLS.Protocol == "SSLv3" {
			score -= 20
			addRec(fmt.Sprintf("Disable deprecated protocol %s; keep only TLSv1.2 and TLSv1.3.", audit.TLS.Protocol))
		}
		if !audit.TLS.ForwardSecrecy {
			score -= 10
			addRec("Enable cipher suites with Forward Secrecy (ECDHE / TLS 1.3).")
		}
		if audit.TLS.DaysRemaining != nil && *audit.TLS.DaysRemaining < 14 {
			score -= 10
			addRec(fmt.Sprintf("Renew TLS certificate urgently (days remaining: %d).", *audit.TLS.DaysRemaining))
		}
	}

	if audit.HTTP.Reachable {
		if audit.Port == 443 && !audit.HTTP.HTTPSEnforced {
			score -= 8
			addRec("Configure forced redirect (301/308) from HTTP (port 80) to HTTPS.")
		}
		for _, chk := range audit.HTTP.HeaderChecks {
			score += chk.ScoreDelta
			if chk.Status == "FAIL" {
				addRec(fmt.Sprintf("Configure %s: %s.", chk.Name, chk.Note))
			} else if chk.Status == "WARN" && (chk.Name == "Server Version Disclosure" || chk.Name == "Content-Security-Policy" || chk.Name == "Strict-Transport-Security") {
				addRec(fmt.Sprintf("Strengthen %s: %s.", chk.Name, chk.Note))
			}
		}
		if audit.HTTP.ScriptsWithoutSRI > 0 {
			var thirdPartyJS []string
			for _, e := range audit.HTTP.ExternalDomains {
				hasScript := false
				for _, u := range e.UsageTypes {
					if u == "script" {
						hasScript = true
						break
					}
				}
				if hasScript && !strings.HasPrefix(e.Category, "Subdomain") && !e.SRIProtected {
					thirdPartyJS = append(thirdPartyJS, e.Domain)
				}
			}
			if len(thirdPartyJS) > 0 {
				pen := 2 * len(thirdPartyJS)
				if pen > 6 {
					pen = 6
				}
				score -= pen
				if len(thirdPartyJS) > 4 {
					thirdPartyJS = thirdPartyJS[:4]
				}
				addRec("Add SRI (integrity='sha384-...') for third-party JS from domains: " + strings.Join(thirdPartyJS, ", ") + ".")
			}
		}

		var exposedMaps []string
		for _, sm := range audit.HTTP.NetworkInspector.SourceMaps {
			if sm.Accessible {
				exposedMaps = append(exposedMaps, sm.Module+".map")
			}
		}
		if len(exposedMaps) > 0 {
			score -= 4
			addRec("Restrict public access to debug source maps: " + strings.Join(exposedMaps, ", ") + ".")
		}

		var badCookies []string
		for _, c := range audit.HTTP.Cookies {
			if c.Status == "FAIL" {
				badCookies = append(badCookies, c.Name)
			}
		}
		if len(badCookies) > 0 {
			pen := 4 * len(badCookies)
			if pen > 10 {
				pen = 10
			}
			score -= pen
			if len(badCookies) > 4 {
				badCookies = badCookies[:4]
			}
			addRec("Set Secure, HttpOnly, and SameSite flags on cookies: " + strings.Join(badCookies, ", ") + ".")
		}
	} else {
		score -= 20
	}

	if len(audit.DNS.CAA) == 0 {
		score -= 2
		addRec("Add a DNS CAA record to restrict certificate authorities for the domain.")
	}
	if len(audit.DNS.Records["MX"]) > 0 && (audit.DNS.SPFStatus == "FAIL" || audit.DNS.DMARCStatus == "FAIL") {
		score -= 4
		addRec("Configure email policies SPF (-all) and DMARC (p=quarantine/reject).")
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	audit.Score = score

	switch {
	case score >= 95 && audit.TLS.Trusted && audit.HTTP.Reachable:
		audit.Grade = "A+"
	case score >= 85:
		audit.Grade = "A"
	case score >= 75:
		audit.Grade = "B"
	case score >= 60:
		audit.Grade = "C"
	case score >= 45:
		audit.Grade = "D"
	default:
		audit.Grade = "F"
	}
	if recs == nil {
		recs = []string{}
	}
	audit.Recommendations = recs
}

func roundMS(d time.Duration) float64 {
	return math.Round(float64(d.Microseconds())/100.0) / 10.0
}
