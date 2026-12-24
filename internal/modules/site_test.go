package modules

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSiteServerForensicsHeadersCookiesAndStack(t *testing.T) {
	headers := map[string]string{
		"server":                 "nginx/1.18.0",
		"etag":                   `"65f1a2b3-1a4"`,
		"x-content-type-options": "nosniff",
		"cf-ray":                 "881234abcd-HEL",
	}

	sf := AnalyzeServerForensics(headers, nil, nil, "")
	if !strings.Contains(strings.ToLower(sf.ServerFamily), "nginx") {
		t.Fatalf("expected Nginx server family, got %+v", sf)
	}
	if !strings.Contains(sf.ETagAnalysis, "Nginx signature") {
		t.Fatalf("expected Nginx ETag signature, got %q", sf.ETagAnalysis)
	}

	prot := DetectPassiveProtection(headers, nil, nil, nil)
	foundCF := false
	for _, p := range prot {
		if strings.Contains(p.Provider, "Cloudflare") {
			foundCF = true
		}
	}
	if !foundCF {
		t.Fatalf("expected Cloudflare detection from cf-ray, got %+v", prot)
	}

	cookies := ParseSetCookieAudit([]string{"PHPSESSID=abc123; Path=/"})
	if len(cookies) != 1 || cookies[0].Name != "PHPSESSID" || cookies[0].Secure || cookies[0].HttpOnly {
		t.Fatalf("unexpected cookie audit: %+v", cookies)
	}

	checks := EvaluateSecurityHeaders(headers, true, "")
	byName := map[string]HeaderCheck{}
	for _, c := range checks {
		byName[c.Name] = c
	}
	if byName["X-Content-Type-Options"].Status != "OK" {
		t.Fatalf("expected X-Content-Type-Options OK, got %+v", byName["X-Content-Type-Options"])
	}
	if byName["Content-Security-Policy"].Status != "FAIL" {
		t.Fatalf("expected missing CSP FAIL, got %+v", byName["Content-Security-Policy"])
	}
}

func TestSiteDOMModulePreloadJSRoutesAndRobots(t *testing.T) {
	htmlDoc := `<!doctype html>
<html>
<head>
  <title>Test App</title>
  <link rel="modulepreload" href="/assets/index-abc123.js">
  <script src="https://cdn.jsdelivr.net/npm/lib.js"></script>
  <script src="/assets/app.js"></script>
</head>
<body><a href="/dashboard">Dash</a></body>
</html>`

	dom := parseInitialDOM(htmlDoc, "https://app.example.com/", map[string]string{})
	foundPreload := false
	for _, u := range dom.LocalScriptURLs {
		if strings.HasSuffix(u, "/assets/index-abc123.js") {
			foundPreload = true
		}
	}
	if !foundPreload {
		t.Fatalf("expected modulepreload .js in LocalScriptURLs, got %v", dom.LocalScriptURLs)
	}
	if len(dom.ExtEntries) == 0 || dom.ExtEntries[0].SRIProtected || dom.ScriptsWithoutSRI < 1 {
		t.Fatalf("expected unprotected external JS host, got entries=%+v noSRI=%d", dom.ExtEntries, dom.ScriptsWithoutSRI)
	}

	js := `fetch("/api/v1/users"); axios.post("/api/v1/auth/login", data);`
	routes := extractRoutesFromJSCode(js)
	joined := strings.Join(routes, " ")
	if !strings.Contains(joined, "/api/v1/users") || !strings.Contains(joined, "/api/v1/auth/login") {
		t.Fatalf("expected extracted JS routes, got %v", routes)
	}

	robots := "User-agent: *\nDisallow: /admin/\nAllow: /public/\nSitemap: https://app.example.com/sitemap.xml\n"
	sitemaps, disallows, allows := parseRobotsTxt(robots)
	if len(sitemaps) != 1 || len(disallows) != 1 || disallows[0] != "/admin/" || len(allows) != 1 {
		t.Fatalf("parseRobotsTxt unexpected: sitemaps=%v disallows=%v allows=%v", sitemaps, disallows, allows)
	}
}

func TestSiteSoft404CalibrationWithHTTPTest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate SPA returning HTTP 200 with a fixed shell for every unknown route.
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Not Found SPA</title></head><body><div id="app">404 page shell content here</div></body></html>`)
	}))
	defer srv.Close()

	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	base, _ := calibrateSoft404(context.Background(), client, srv.URL)
	if base.StatusCode != 200 || base.Title != "Not Found SPA" || base.BodyLen == 0 {
		t.Fatalf("expected Soft-404 baseline calibrated for SPA 200, got %+v", base)
	}
	if !isSoft404Response(base, srv.URL, 200, "", "Not Found SPA", base.BodyLen, "Home", 500) {
		t.Fatal("expected matching SPA 200 response to be classified as Soft-404")
	}
	if isSoft404Response(base, srv.URL, 200, "", "Admin Login", base.BodyLen+4000, "Home", 500) {
		t.Fatal("expected distinct real page not to be classified as Soft-404")
	}
}
