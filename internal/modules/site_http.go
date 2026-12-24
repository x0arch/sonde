package modules

import (
	"context"
	"fmt"
	"github.com/x0arch/sonde/internal/netx"
	"html"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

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
	baseDom := netx.RegisteredDomainGuess(selfHost)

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
		c80 := netx.NewHTTPClient(proxy, t80, true, false)
		req80, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+hostname+"/", nil)
		if err == nil {
			netx.ApplyDefaultHeaders(req80)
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

	client := netx.NewHTTPClient(proxy, timeout, true, false)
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
