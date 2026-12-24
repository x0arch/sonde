package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/x0arch/sonde/internal/netx"
	"html"
	"io"
	"math"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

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
	netx.ApplyDefaultHeaders(req)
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
			netx.ApplyDefaultHeaders(req)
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
	clientNoRedir := netx.NewHTTPClient(proxy, t, true, false)
	defer clientNoRedir.CloseIdleConnections()
	clientFollow := netx.NewHTTPClient(proxy, t, true, true)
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
				netx.ApplyDefaultHeaders(req)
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
					netx.ApplyDefaultHeaders(req)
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
