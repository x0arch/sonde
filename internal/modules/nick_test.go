package modules

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeGenericNickSiteSoft404AndValidHit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		// Platform A: real profile exists for /valid/alice, 404 for canary.
		case "/valid/alice":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>Alice Dev (@alice) — CodeHost</title><meta name="description" content="Systems engineer building Go tools."></head><body><h1>Alice Dev</h1><p>alice</p></body></html>`)
		case "/spa/alice":
			// Platform B: SPA Soft-404 returns identical 200 shell for both real and nonexistent usernames.
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>App Shell</title></head><body><div id="root">Loading...</div></body></html>`)
		case "/ru404/alice":
			// Platform C: returns HTTP 200 with Russian "not found" marker.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><head><title>404</title></head><body><h1>Страница не найдена</h1></body></html>`)
		default:
			if len(r.URL.Path) > 5 && r.URL.Path[:5] == "/spa/" {
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, `<html><head><title>App Shell</title></head><body><div id="root">Loading...</div></body></html>`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "Not Found")
		}
	}))
	defer srv.Close()

	clientNoRedir := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	ctx := context.Background()
	canary := "zz_nonexistent_canary_98765"

	// 1. Valid profile must be confirmed with extracted title/bio.
	specValid := NickSiteSpec{Name: "CodeHost", Category: "Dev", ProfileURL: srv.URL + "/valid/%s"}
	hit, isFP, err := probeGenericNickSite(ctx, clientNoRedir, specValid, "alice", canary)
	if err != nil || isFP || hit == nil {
		t.Fatalf("expected valid hit, got hit=%+v isFP=%v err=%v", hit, isFP, err)
	}
	if hit.DisplayName == "" || hit.Bio == "" {
		t.Fatalf("expected extracted DisplayName and Bio, got %+v", hit)
	}

	// 2. SPA Soft-404 trap must be filtered out via canary differential.
	specSPA := NickSiteSpec{Name: "SPASite", Category: "Social", ProfileURL: srv.URL + "/spa/%s"}
	hitSPA, isFPSPA, err := probeGenericNickSite(ctx, clientNoRedir, specSPA, "alice", canary)
	if err != nil || hitSPA != nil || !isFPSPA {
		t.Fatalf("expected SPA Soft-404 to be filtered as FP, got hit=%+v isFP=%v err=%v", hitSPA, isFPSPA, err)
	}

	// 3. Russian HTML Soft-404 marker must be filtered out even on HTTP 200.
	specRU := NickSiteSpec{Name: "Habr", Category: "CIS", ProfileURL: srv.URL + "/ru404/%s", NotFound: []string{"Страница не найдена"}}
	hitRU, isFPRU, err := probeGenericNickSite(ctx, clientNoRedir, specRU, "alice", canary)
	if err != nil || hitRU != nil || !isFPRU {
		t.Fatalf("expected Russian Soft-404 marker to be filtered as FP, got hit=%+v isFP=%v err=%v", hitRU, isFPRU, err)
	}
}

func TestPrettyNickProfileURL(t *testing.T) {
	cases := []struct {
		site, nick, raw, want string
	}{
		{"Duolingo", "alice", "https://www.duolingo.com/2017-06-30/users?username=alice", "https://www.duolingo.com/profile/alice"},
		{"Wikipedia (EN)", "alice", "https://en.wikipedia.org/w/api.php?action=query", "https://en.wikipedia.org/wiki/User:alice"},
		{"Wikipedia (RU)", "alice", "https://ru.wikipedia.org/w/api.php?action=query", "https://ru.wikipedia.org/wiki/User:alice"},
		{"iNaturalist", "alice", "https://api.inaturalist.org/v1/users/autocomplete?q=alice", "https://www.inaturalist.org/people/alice"},
		{"Monkeytype", "alice", "https://api.monkeytype.com/users/alice/profile", "https://monkeytype.com/profile/alice"},
		{"GitHub", "alice", "https://github.com/alice", "https://github.com/alice"},
	}
	for _, tc := range cases {
		if got := prettyNickProfileURL(tc.site, tc.raw, tc.nick); got != tc.want {
			t.Errorf("prettyNickProfileURL(%q, %q) = %q, want %q", tc.site, tc.nick, got, tc.want)
		}
	}
}
